"""The tool-boundary gate — maps an agent's tool call to a ProposedAction, runs the
preflight, and (on HALT) proposes a one-click fix.

This is the reusable core the MCP server (and any other surface) wraps. The contract is
`action_from_tool_call`: it translates the tools agents actually call (deploy, install,
write/edit/run) into assertions over the same entity vocabulary the extractors emit, so a
belief from `.env`/deps/decisions can gate a real action. Everything stays local and
in-process; the only thing that leaves is the signed receipt the dev chooses to share.
"""
from __future__ import annotations

import os
import re
import shlex
from pathlib import Path
from typing import Optional

from . import builtins as B
from . import conflict as C
from . import extractors as X
from . import lock as L
from . import policy as P
from . import receipt as R
from .conflict import ProposedAction, TypedBelief
from .decision import PreflightGate, halt_summary

# import / require markers for the banned-pattern scan.
#
# `\bimport\b`-anchored, NOT line-anchored: a coding agent's real actions are
# `python -c 'import X'` and multi-module `import a, b` — where the keyword sits mid-line,
# after a quote, or the second module has no keyword of its own. The line-anchored scanner saw
# almost none of these. `_IMPORT_RE` captures the whole module list after `import`; the caller
# splits it. `_FROM_RE` requires the trailing `import` so the English word "from" (as in "data
# from the API") does not get mistaken for a Python from-import and ban a random next word.
_IMPORT_RE = re.compile(
    r"\bimport\s+([A-Za-z_][\w.]*(?:\s+as\s+\w+)?(?:\s*,\s*[A-Za-z_][\w.]*(?:\s+as\s+\w+)?)*)")
_FROM_RE = re.compile(r"\bfrom\s+([A-Za-z_][\w.]*)\s+import\b")
_REQUIRE_RE = re.compile(r"""require\(\s*['"]([\w@./-]+)['"]\s*\)""")
_DYNIMPORT_RE = re.compile(r"""(?:__import__|import_module)\(\s*['"]([\w.]+)['"]""")
# JS/TS ESM: `import X from "m"`, `import {a} from "m"`, `import "m"`, and dynamic `import("m")`.
# The module is always the QUOTED string, not the binding name — the Python _IMPORT_RE would
# otherwise capture `X` (the local binding) and miss the real module.
_ESM_RE = re.compile(r"""\bimport\b[^'"\n;]*?['"]([^'"\n]+)['"]""")
_ESM_DYN_RE = re.compile(r"""\bimport\(\s*['"]([^'"\n]+)['"]\s*\)""")

# Package-manager install invocations inside a shell command string. Captures the first
# non-flag token after the install verb, plus an optional ==/@ version. Covers the forms a
# coding agent actually emits: pip/pip3/python -m pip, uv pip, npm/pnpm/yarn add|install, poetry
# add. A best-effort scanner by nature — the gate documents that it recognizes a vocabulary.
_INSTALL_RE = re.compile(
    r"""(?:pip3?|pipenv|python3?\s+-m\s+pip|uv\s+pip|uv|npm|pnpm|yarn|poetry|gem|cargo)\s+
        (?:install|add|ci|i)\b
    """, re.X)

# Flags that consume the NEXT token, so it is a value and not a package. Without this,
# `pip install -r requirements.txt` records a package called "requirements.txt".
_FLAGS_WITH_VALUE = {
    "-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url",
    "-t", "--target", "--prefix", "--root", "-f", "--find-links", "-e", "--editable",
    "--registry", "--prefix-path", "-d", "--save-dev",
}
# A package spec may pin with ==, @, >=, <=, ~=, !=, >, < — split on the first of them.
_VER_SPLIT_RE = re.compile(r"(==|>=|<=|~=|!=|@|>|<)")
# Where a shell command segment ends. Anything past this belongs to a different command and
# must not be swept up as packages of this one.
_SEGMENT_END_RE = re.compile(r"[;&|\n><]")

_DEPLOY_RE = re.compile(
    r"""(?:--target|--env(?:ironment)?)[=\s]\s*(?P<target>[\w.\-/]+)""")
# Shell env bindings: `export FOO=bar`, and inline `FOO=bar cmd`. Captured so a belief like
# `equals env:DEPLOY_TARGET staging` catches `DEPLOY_TARGET=production ./deploy.sh`.
_ENV_ASSIGN_RE = re.compile(
    r"""(?:^|[;&|\n]|\bexport\s+)\s*([A-Za-z_]\w*)\s*=\s*(['"]?)([^\s'";|&]+)\2""")


def _top_module(name: str) -> str:
    """`os.path` → `os`, `boto3 as b` → `boto3`: the top-level package a Python name resolves to."""
    return name.strip().split(" as ")[0].strip().split(".")[0].strip()


def _npm_root(spec: str) -> str:
    """The package a JS module spec belongs to, subpath stripped:
    `aws-sdk/clients/s3` → `aws-sdk`; `@aws-sdk/client-s3/x` → `@aws-sdk/client-s3`.
    Recording the ROOT means a ban on the package catches every subpath import of it without
    needing prefix logic in the shared conflict predicate."""
    spec = spec.strip()
    parts = spec.split("/")
    if spec.startswith("@") and len(parts) >= 2:
        return "/".join(parts[:2])
    return parts[0]


def _scan_libs(content: str) -> list[str]:
    """Module names imported by `content`: Python statement/dynamic, and JS require/ESM/dynamic."""
    libs: set[str] = set()
    for mod_list in _IMPORT_RE.findall(content):            # "os, boto3 as b" → os, boto3
        libs |= {_top_module(part) for part in mod_list.split(",")}
    libs |= {_top_module(m) for m in _FROM_RE.findall(content)}
    libs |= {_top_module(m) for m in _DYNIMPORT_RE.findall(content)}
    for spec in _REQUIRE_RE.findall(content):
        libs.add(_npm_root(spec))
    for spec in _ESM_RE.findall(content) + _ESM_DYN_RE.findall(content):
        libs.add(_npm_root(spec))
    return sorted(x for x in libs if x)


# Install forms that take their package list from a MANIFEST rather than the command line.
# `pip install -r requirements.txt`, `npm install` with no operands, `npm ci`, `poetry install`,
# `pipenv install` — the most common way anyone installs anything.
_MANIFEST_FLAGS = {"-r", "--requirement"}
_MANIFEST_FILES = ("requirements.txt", "requirements-dev.txt", "package.json")


def _is_manifest_install(content: str) -> bool:
    """True when an install command takes its package list from a file rather than the CLI."""
    for m in _INSTALL_RE.finditer(content):
        rest = content[m.end():]
        end = _SEGMENT_END_RE.search(rest)
        segment = rest[: end.start()] if end else rest
        toks = [t.strip("\"'") for t in segment.split()]
        if any(t in _MANIFEST_FLAGS for t in toks):
            return True
        # no operands at all -> the manifest is the operand (npm install, poetry install, npm ci)
        if not [t for t in toks if t and not t.startswith("-")]:
            return True
    return False


def _manifest_packages(repo_root, segment: str) -> tuple[list[tuple[str, str]], list[str]]:
    """(packages, unresolved) for an install that reads its package list from a file.

    A gate that only understands packages named on the command line does not gate the way people
    actually install things. `pip install -r requirements.txt` was a clean signed ALLOW even with a
    banned package sitting in the file, and so were bare `npm install`, `npm ci`, `poetry install`
    and `pipenv install`. The bypass needed no cleverness — it is the normal workflow.

    The manifests are already parsed by the same extractors that build the belief set, so the
    packages an install would pull are knowable without guessing. Where a manifest cannot be read
    the caller is told (`unresolved`) rather than handed silence: an unrecognised install must not
    look like a checked one.
    """
    if repo_root is None:
        return [], ["no repo root available to resolve the manifest"]
    root = Path(repo_root)
    named = [t.strip("\"'") for t in segment.split()]
    wanted: list[Path] = []
    for i, tok in enumerate(named):
        if tok in _MANIFEST_FLAGS and i + 1 < len(named):
            wanted.append(root / named[i + 1])
    from_defaults = not wanted
    if from_defaults:                    # bare `npm install` / `poetry install` / `npm ci`
        wanted = [root / n for n in _MANIFEST_FILES]

    pkgs: list[tuple[str, str]] = []
    unresolved: list[str] = []
    read_any = False
    for f in wanted:
        if not f.is_file():
            if f.name not in _MANIFEST_FILES:      # an explicitly named file that is not there
                unresolved.append(f"{f.name}: not found")
            continue
        read_any = True
        try:
            text = f.read_text(encoding="utf-8")
        except Exception as exc:
            unresolved.append(f"{f.name}: {type(exc).__name__}")
            continue
        extractor = X.from_package_json if f.name == "package.json" else X.from_requirements_txt
        try:
            for b in extractor(text):
                bare = b.entity.split(":", 1)[-1]
                pkgs.append((bare, b.value if b.rule == C.RULE_SATISFIES else C.VERSION_UNKNOWN))
        except Exception as exc:
            unresolved.append(f"{f.name}: {type(exc).__name__}")
    if from_defaults and not read_any and not unresolved:
        # `poetry install` and `pipenv install` are recognized as manifest-driven, then
        # resolved against a list containing neither pyproject.toml nor Pipfile — and
        # because the names it DID look for are in `_MANIFEST_FILES`, their absence was
        # not even recorded. The result was a signed ALLOW asserting nothing at all,
        # which is the same receipt an install of nothing produces. This module's own
        # docstring already forbids that: an unrecognised install must not look like a
        # checked one.
        #
        # Only for the DEFAULT list. A file the user named explicitly (`-r foo.txt`) and
        # that is not there installs nothing at all, because the command itself fails —
        # announcing uncertainty about a command that cannot act is a false positive with
        # no security benefit, and false positives are what get the gate uninstalled.
        unresolved.append(
            "no manifest resolved for this install (looked for: "
            + ", ".join(sorted({f.name for f in wanted})) + ")")
    return pkgs, unresolved


def _scan_installs(content: str) -> list[tuple[str, str]]:
    """(package, version) pairs from package-manager install commands in `content`.

    EVERY package in the command, not just the first, and quoting does not hide one. The previous
    version bound the install verb and a single unquoted package name into one regex, which meant
    a ban was evaded by two of the most ordinary things a person types:

        pip install requests banned_pkg     -> matched "requests", never looked further: ALLOW
        pip install "banned_pkg"            -> the leading quote failed [@\\w], no match at all: ALLOW

    Both were confirmed against the real gate before this change. A banned package installing
    cleanly because a second package was listed is the gate failing at the one job it has, so the
    verb and the operands are now parsed separately: find the verb, take the rest of that shell
    segment, and tokenize it.
    """
    out: list[tuple[str, str]] = []
    for m in _INSTALL_RE.finditer(content):
        # Operands run to the end of THIS command only — a `&&` or `|` starts a different one,
        # and sweeping past it would attribute another command's arguments to this install.
        rest = content[m.end():]
        end = _SEGMENT_END_RE.search(rest)
        segment = rest[: end.start()] if end else rest

        skip_next = False
        for raw in segment.split():
            if skip_next:                     # this token is the previous flag's value
                skip_next = False
                continue
            tok = raw.strip("\"'")            # quoting must not conceal a package
            if not tok:
                continue
            if raw.startswith("-") or tok.startswith("-"):
                if tok.split("=")[0] in _FLAGS_WITH_VALUE and "=" not in tok:
                    skip_next = True
                continue
            if "://" in tok or tok.startswith("."):   # a URL or a local path, not a package name
                continue
            if tok.startswith("@"):
                # `@scope/pkg` is a name, not a version pin — splitting on the LEADING @
                # would record the package as an empty string, so the old code kept the
                # whole token and `npm install @scope/pkg@1.2.3` asserted
                # `dep:@scope/pkg@1.2.3`: a package that does not exist. The @ that opens
                # a scope and the @ that pins a version are different characters in the
                # same string — the name is everything before the LAST one.
                at = tok.rfind("@")
                name, ver = (tok[:at], tok[at + 1:]) if at > 0 else (tok, "")
            else:
                parts = _VER_SPLIT_RE.split(tok, maxsplit=1)
                name = parts[0]
                ver = parts[2] if len(parts) > 2 else ""
            name = name.strip()
            if not name:
                continue
            out.append((name, ver.strip() or C.VERSION_UNKNOWN))
    return out


# Arg names that carry TEXT THIS ACTION IS ABOUT TO WRITE. `content` was the only one
# the scanners read, so an Edit's `new_string`, a str_replace_editor's `file_text`/
# `new_str` and a NotebookEdit's `new_source` all carried banned imports, banned
# packages and banned literals straight through: the same channel, a different key.
_CONTENT_KEYS = ("content", "code", "command", "cmd", "script", "input",
                 "new_string", "new_source", "file_text", "new_str", "text")
# Arg names that carry the TARGET PATH. `str_replace_editor` is declared write-capable
# in `_WRITEISH_TOOLS` and its real API is `path` — not one of its arg names was
# `file_path`, so all three of its verbs walked through the self-protection set clean.
_PATH_KEYS = ("file_path", "notebook_path", "path", "file", "filename", "target_file")


def _edit_elements(args: dict) -> list:
    """`edits[]` was unhandled EVERYWHERE in the codebase — nothing indexed it. A
    MultiEdit whose array carries the targets asserted nothing at all, so a batch that
    edits a protected file rode a clean receipt."""
    out = []
    for key in ("edits", "operations", "changes"):
        v = args.get(key)
        if isinstance(v, (list, tuple)):
            out.extend(e for e in v if isinstance(e, dict))
    return out


def _content_of(args: dict) -> str:
    """Everything in the args that could carry code or a command, joined for scanning."""
    parts = [args.get(k) for k in _CONTENT_KEYS]
    for element in _edit_elements(args):
        parts.extend(element.get(k) for k in _CONTENT_KEYS)
    return "\n".join(str(p) for p in parts if p)


def _structured_paths(args: dict) -> list:
    """Every path this call names through a structured arg, top level and inside
    `edits[]`."""
    out = [args.get(k) for k in _PATH_KEYS]
    for element in _edit_elements(args):
        out.extend(element.get(k) for k in _PATH_KEYS)
    return [str(p) for p in out if p]


def _entity_key(prefix: str, name: str) -> str:
    """An assert key in the spec's identity charset (printable ASCII), always.

    The scanners read whatever the repo contains, and what a repo contains is not ASCII by
    construction: `_IMPORT_RE`'s `\\w` is Unicode in Python 3, `_ESM_RE` captures any code
    point between the quotes including control characters, and `_ENV_ASSIGN_RE` accepts
    accented identifiers. `import café` therefore minted a signed receipt whose assert key
    all three published verifiers refuse outright ("must be printable ASCII"). Encoding at
    the producer is the fix CONFORMANCE.md §3 names; dropping the name instead would have
    turned an unrepresentable ban into a silent ALLOW."""
    return C.to_id_safe(f"{prefix}:{name}")


def _assert_package(asserts: dict, name: str, version: str) -> None:
    """Record an install under BOTH vocabularies so a ban either way (lib: or dep:) catches it.

    The version rides on dep: (where a satisfies constraint lives); lib: only needs presence
    for an excludes ban. setdefault so an explicit import assertion is not overwritten.

    (The KNOWN DIVERGENCE this docstring used to carry — "a ban that fires here via the
    sibling vocabulary would recompute as ALLOW there ... Left as-is deliberately, and
    blocking publish" — is CLOSED as of 2026-08-09, and it was closed in the direction the
    note said was impossible. The gate no longer cross-maps at lookup time; the sibling ban
    is expanded into a real belief in the snapshot before signing, so the receipt carries the
    fact and the verifier finds it by exact match. Writing both keys here remains correct and
    is now belt to that braces: an install genuinely both installs the dep and makes the lib
    importable, so both assertions are true of the action.)
    """
    asserts[_entity_key("dep", name)] = version
    asserts.setdefault(_entity_key("lib", name), "install")


# ─────────────────────────── path: entities (CONSTITUTIONS.md §4.5, step 1) ───────────────────────────
#
# The gate could not express "do not touch this file": conflict() walks action.asserts
# only, and nothing ever asserted a path. These helpers add the vocabulary — by ANCESTOR
# ASSERTION, not by prefix matching on the rule side. The action asserts the file and
# every ancestor directory (with trailing slash), so a directory ban is plain set
# membership under the existing `excludes` predicate. Prefix matching on the rule side is
# the rejected alternative for a measured reason: it silently makes `ban path:src/lib`
# catch `src/library.ts` — a correctness bug two of the source designs proposed.
#
# Two disciplines, both from measurement (results/constitutions_q1_replay/REPORT.md):
# - Structured args (Write/Edit/NotebookEdit file_path) assert always — replayed over
#   24,417 real tool calls: 6 fires, zero false.
# - Bash asserts ONLY in parsed WRITE positions (redirect targets; sed -i / tee / mv /
#   cp / rm / chmod / touch / truncate arguments). Bare literal mentions would have
#   fired 597 times at ~100:1 noise on the same corpus — the key-loading house pattern,
#   greps, heredocs — which is alarm-fatigue death. A token containing `$`, backtick, or
#   `~` is unresolvable without a shell and is SKIPPED here (step 3's `<family>:
#   unresolved` is where that fails closed once path rules are in force).
#
# Read is deliberately NOT asserted in step 1: this is a write barrier, a `ban path:docs/`
# in the wild means "don't modify", and firing it on Read would over-refuse routine
# operations no rules file intends to stop. Read-gating is a different product surface.
#
# Normalization is PURE-LEXICAL (posixpath.normpath) and repo-relative: `src/../.sagrada/x`
# asserts `path:.sagrada/`; a path outside the repo root asserts nothing (not this gate's
# jurisdiction); symlink resolution needs the filesystem and is therefore out — a receipt
# must recompute from its own bytes. Known limit, stated rather than papered over.

_WRITEISH_TOOLS = {"write", "edit", "multiedit", "notebookedit", "create_file",
                   "str_replace_editor", "save", "append"}

# The redirect FAMILY, not one spelling of it. The previous regex —
# `(?<![<>&\d])>{1,2}\s*([^\s;|&<>()`$]+)` — modelled exactly one shape: a bare `>`/`>>`
# with nothing before it and an unquoted target after it. Everything else in POSIX/bash
# redirection asserted no path at all and rode a clean signed ALLOW:
#
#   fd-numbered   1> 2> 9> 1>> 2>>  exec 3>   the `\d` added to reject the `2` in `2>&1`
#                                             rejected the `2` in `2> file` with it
#   combining     &>  &>>  >|  2>|            `&` sat in the same lookbehind, and `>|` was
#                                             torn in half by the segment splitter
#   >& named                                  bash's other spelling of `&>`
#   quoted        > "path"  > 'path'          asserted path:"..." — quotes and all — which
#                                             under the exact-match law equals no rule
#                                             anyone would ever write
#
# The discriminator between "opens a file" and "duplicates a descriptor" is the TARGET,
# never the operator: `>&2`, `2>&1` and `>&-` name a descriptor (all digits, or `-`),
# while `>& log.txt` names a file. Keeping that distinction is what lets the family widen
# without re-firing on `2>&1 | tail`, which the Q1 replay measured as ordinary traffic.
_REDIRECT_RE = re.compile(r"""
    (?:\d+|&)?                       # optional fd number, or & for both streams
    >{1,2}                           # > or >>
    [|&]?                            # >| clobber-override, or >& (dup or named target)
    \s*
    (?P<target> "[^"\n]*" | '[^'\n]*' | [^\s;|&<>()`$]+ )
""", re.X)
# `|` is a segment separator EXCEPT immediately after `>`, where it is part of the `>|`
# clobber-override operator. Splitting there put the operator and its target in different
# segments, so `>|` was invisible twice over — and `>|` is the one form whose entire
# purpose is to overwrite a file that `set -o noclobber` was protecting.
_SEGMENT_SPLIT_RE = re.compile(r"(?:&&|\|\||(?<!>)[;|]|\n|(?<![>&])&(?!&))")
_UNRESOLVABLE_CHARS = ("$", "`", "~", "*", "?")

def _repo_rel_path(p: str, repo_root) -> Optional[str]:
    """Repo-relative, lexically normalized POSIX path — or None if outside the repo."""
    if not p:
        return None
    import posixpath
    p = str(p).replace("\\", "/")
    if repo_root is not None:
        root = str(Path(repo_root)).replace("\\", "/").rstrip("/") + "/"
        if p.startswith(root):
            p = p[len(root):]
        elif p.startswith("/"):
            return None                      # absolute, not under this repo
    elif p.startswith("/"):
        return None                          # absolute with no root to relativize against
    rel = posixpath.normpath(p)
    if rel.startswith("..") or rel in (".", ""):
        return None                          # escapes the repo (or names it)
    return rel

def _names_repo_root(p: str, repo_root) -> bool:
    """True when this token names the repo root itself. `_repo_rel_path` hands that back
    as None because `.` "names the repo", which is out of jurisdiction for a WRITE and
    squarely in jurisdiction for an `rm -rf .` — that one command destroys CLAUDE.md,
    AGENTS.lock, decisions.sagrada and .sagrada/ together."""
    if not p or repo_root is None:
        return False
    import posixpath
    p = str(p).replace("\\", "/")
    root = str(Path(repo_root)).replace("\\", "/").rstrip("/")
    if p == root:
        return True
    if p.startswith(root + "/"):
        p = p[len(root) + 1:]
    elif p.startswith("/"):
        return False
    return posixpath.normpath(p) == "."


def _assert_path(asserts: dict, file_path: str, repo_root, verb: str) -> None:
    rel = _repo_rel_path(file_path, repo_root)
    if rel is None:
        return
    parts = rel.split("/")
    # Ancestors of a removal are MODIFIED, not removed — `rm -rf src/generated_old`
    # does not remove `src`. Recording them as "remove" made `assert_removal_scope`
    # treat every sibling under `src/` as destroyed, which is a false HALT and the
    # direction that gets the gate uninstalled.
    ancestor_verb = "write" if verb == "remove" else verb
    for i in range(1, len(parts)):
        asserts.setdefault(C.to_id_safe("path:" + "/".join(parts[:i]) + "/"), ancestor_verb)
    asserts.setdefault(C.to_id_safe("path:" + rel), verb)
    if str(file_path).rstrip().endswith("/"):
        # An explicit trailing slash NAMES a directory. `mv notes.md src/generated/`
        # normalized to `src/generated` and so never matched `ban path:src/generated/`:
        # writing one file into a banned directory HALTed while relocating files into
        # it passed.
        asserts.setdefault(C.to_id_safe("path:" + rel + "/"), verb)
    if verb == "remove":
        # `posixpath.normpath` strips the trailing slash, so `rm -rf .sagrada` and
        # `rm -rf .sagrada/` both asserted only `path:.sagrada` while the rule everyone
        # writes — and the builtin itself — is `path:.sagrada/`. A removal target may be
        # a directory whatever the spelling, so it asserts BOTH forms. The ancestor loop
        # above is empty for a one-segment path, which is why neither spelling of the
        # single most destructive command in the set matched anything.
        asserts.setdefault(C.to_id_safe("path:" + rel + "/"), verb)

def _unquote(tok: str) -> str:
    """Strip one layer of matching shell quotes. The redirect scanner is a regex where
    the verb-argument scanner is `shlex`, so `> "CLAUDE.md"` asserted
    `path:"CLAUDE.md"` while `tee "CLAUDE.md"` asserted `path:CLAUDE.md` — the same
    write of the same file in the same language, two different entities, and under the
    exact-match law the quoted one matches no rule a human would ever write. A quote
    character in a `path:` entity is always a parse artifact."""
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "\"'":
        return tok[1:-1]
    return tok


# Commands that RUN ANOTHER COMMAND. Their own name is never the thing being run, so
# leaving them as the head made the write-verb table match on `sudo` and the real verb
# ride through invisibly — with no `unresolved` marker, so the receipt was not merely
# wrong, it was confidently clean.
_WRAPPER_HEADS = {"env", "sudo", "doas", "nice", "nohup", "time", "command", "builtin",
                  "stdbuf", "timeout", "ionice", "setsid", "chroot", "xargs", "nptl"}
# Flags that consume the NEXT token, PER WRAPPER. A single shared set is wrong and was
# measured wrong: `-i` takes a value for `stdbuf` and takes none for `env`, so a global
# set made `env -i rm AGENTS.lock` swallow `rm` as the flag's value and the removal
# disappeared.
_WRAPPER_VALUE_FLAGS = {
    "sudo": {"-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--close-from",
             "-r", "--role", "-t", "--type", "-h", "--host"},
    "doas": {"-u", "-C"},
    "xargs": {"-I", "-L", "-P", "-a", "--arg-file", "-d", "--delimiter", "-E", "-e",
              "-s", "--max-chars", "-n", "--max-args", "--max-procs"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "--class", "-n", "--classdata", "-p", "--pid"},
    "stdbuf": {"-i", "--input", "-o", "--output", "-e", "--error"},
    "chroot": {"--userspec", "--groups"},
}
_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")


def _unwrap_prefixes(words: list) -> list:
    """Peel `sudo`/`env`/`timeout 5`/`nohup nice`/`xargs` … off the front so the head is
    the command that actually runs. Bounded depth: a wrapper chain is short in real
    commands, and an unbounded loop on adversarial input is its own defect."""
    for _ in range(6):
        if not words:
            return words
        head = words[0].rsplit("/", 1)[-1]
        if head not in _WRAPPER_HEADS:
            return words
        value_flags = _WRAPPER_VALUE_FLAGS.get(head, frozenset())
        rest, i = words[1:], 0
        while i < len(rest):
            w = rest[i]
            if w.startswith("-"):
                i += 2 if (w in value_flags and "=" not in w) else 1
                continue
            # `env FOO=1 cmd` — an assignment, not the command
            if "=" in w and w.split("=", 1)[0].replace("_", "").isalnum():
                i += 1
                continue
            # `timeout 5 cmd` / `timeout 1.5s cmd` — the duration operand
            if head == "timeout" and _DURATION_RE.match(w):
                i += 1
                continue
            break
        words = rest[i:]
    return words


def _dash_c_payloads(words: list):
    """The script text of `sh -c '<script>'`. The script is right there in the bytes the
    gate is already looking at, so declining to read it was a choice to be blind: a
    wrapper around a shell (`sudo sh -c 'rm AGENTS.lock'`) announced `cmd:unresolved`
    at best, and on a repo whose only rules are the builtin path bans that announcement
    has no guard and the write walked through clean."""
    for i, w in enumerate(words[:-1]):
        if w == "-c" or (w.startswith("-") and not w.startswith("--") and "c" in w[1:]):
            return [words[i + 1]]
    return []


def _echoed_literals(words: list) -> list:
    """Operands a preceding `echo`/`printf` puts on stdout — which is where a piped
    `xargs` gets its operands. `echo AGENTS.lock | xargs rm` names the file it deletes
    in its own bytes; only the plumbing was hiding it. Restricted to echo/printf on
    purpose: `ls *.pyc | xargs rm` is unresolvable without running the shell and must
    stay unresolved rather than become a guess."""
    if not words or words[0].rsplit("/", 1)[-1] not in ("echo", "printf"):
        return []
    return [w for w in words[1:] if not w.startswith("-")]


# separators kept in the split output, because whether the PREVIOUS separator was a pipe
# decides where a stdin-consuming command's operands came from
_SEGMENT_SPLIT_CAP_RE = re.compile(r"(&&|\|\||(?<!>)[;|]|\n|(?<![>&])&(?!&))")


def _quote_spans(s: str):
    """Index -> True when that character sits inside a quoted string. Splitting on a
    separator inside quotes invented a command that never existed: `git commit -m
    'fix; cd tests' && echo pwned > AGENTS.lock` split at the `;` INSIDE the message,
    so a segment beginning `cd tests'` withdrew the cwd and the real write behind it
    went unchecked. The text an agent writes must not be able to restructure the
    parse of the command that writes it.
    A backslash used to be an ordinary character here, so `echo \\" ; touch CLAUDE.md`
    opened a quote that never closed and every separator after it read as quoted data —
    the command behind it asserted nothing at all. Escaping follows POSIX: outside quotes
    and inside double quotes a backslash escapes the next character; inside single quotes
    it is literal."""
    inside, quote = [False] * len(s), None
    i = 0
    while i < len(s):
        ch = s[i]
        if quote == "'":
            inside[i] = True
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\" and quote != "'" and i + 1 < len(s):
            # the backslash and what it escapes share the state of where they sit, and
            # the escaped character can never open, close, or separate anything
            inside[i] = inside[i + 1] = quote is not None
            i += 2
            continue
        if quote:
            inside[i] = True
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            inside[i] = True
        i += 1
    return inside


def _split_segments(command: str):
    """[seg, sep, seg, sep, …] like `_SEGMENT_SPLIT_CAP_RE.split`, but only on
    separators that are OUTSIDE quotes."""
    inside = _quote_spans(command)
    out, last = [], 0
    for m in _SEGMENT_SPLIT_CAP_RE.finditer(command):
        if inside[m.start()]:
            continue
        out.append(command[last:m.start()])
        out.append(m.group(0))
        last = m.end()
    out.append(command[last:])
    return out


def _cut_at_redirect(seg: str) -> str:
    """The command part of a segment, up to its first redirect. Quote-aware, because
    `bash -c 'echo pwned > AGENTS.lock'` has its `>` inside the payload: cutting there
    left an unbalanced quote, `shlex` raised, and the whole segment was skipped —
    including the `sh -c` recursion that would have caught the write."""
    inside = _quote_spans(seg)
    for i, ch in enumerate(seg):
        if ch == ">" and not inside[i]:
            return seg[:i]
    return seg


def _strip_comments(command: str) -> str:
    """Drop `#` comments, quote-aware. A comment is not a command, and the old
    whole-command regex read one as if it were: `echo pwned > AGENTS.lock # mktemp`
    was a signed, clean ALLOW because the word `mktemp` appeared ANYWHERE in the raw
    text. The attacker picks the bytes he writes, and those bytes decided whether the
    write was checked."""
    out = []
    for line in command.split("\n"):
        res, quote, i = [], None, 0
        while i < len(line):
            ch = line[i]
            if quote:
                res.append(ch)
                if ch == quote:
                    quote = None
                elif ch == "\\" and quote == '"' and i + 1 < len(line):
                    i += 1
                    res.append(line[i])
            elif ch in "\"'":
                quote = ch
                res.append(ch)
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                break                      # rest of the line is a comment
            else:
                res.append(ch)
            i += 1
        out.append("".join(res))
    return "\n".join(out)


_CWD_VERBS = {"cd", "pushd", "popd", "chdir"}


def _cwd_after(seg: str, cwd, shlex):
    """The working directory AFTER this segment runs, or None when it stops being
    knowable from the bytes.

    Ordering is the whole point. The old code computed one `cwd_known` boolean for the
    entire command by regex-searching the raw text, so a trailing `cd .` reached back in
    time and un-resolved a write that had already been fully parsed — and the two
    tokens the review used to do it (`# mktemp`, `cd .`) were not commands and not a
    cwd change respectively. `cd .` and `cd ./` are lexical no-ops: the cwd after them
    is the cwd before them, resolvable with no shell at all."""
    try:
        words = _strip_grouping(shlex.split(_cut_at_redirect(seg)))
    except ValueError:
        return None
    words = _skip_env_prefix(_unwrap_prefixes(words))
    if not words:
        return cwd
    head = words[0].rsplit("/", 1)[-1]
    if head not in _CWD_VERBS:
        return cwd
    operands = [w for w in words[1:] if not w.startswith("-")]
    if head == "popd" or not operands:
        return None                        # back to somewhere we did not track
    target = operands[0]
    if any(c in target for c in _UNRESOLVABLE_CHARS):
        return None                        # `cd $(mktemp -d)` — needs a shell
    import posixpath
    if target.startswith("/"):
        return posixpath.normpath(target)
    if cwd is None:
        return None
    return posixpath.normpath(str(cwd).rstrip("/") + "/" + target)


def _scan_write_paths(command: str, cwd=None, _depth: int = 0):
    """(token, verb, cwd_at_that_point) for every path in a WRITE position.

    Conservative by construction: a missed write is recoverable under-enforcement, a
    false HALT is not. The cwd travels WITH each write because it is a property of the
    moment that write is parsed, not of the command as a whole."""
    import shlex
    parts = _split_segments(_strip_comments(command))
    prev_raw, prev_sep, cur = None, None, cwd
    for idx in range(0, len(parts), 2):
        seg = parts[idx]
        sep_before, prev_sep = prev_sep, parts[idx + 1] if idx + 1 < len(parts) else None
        yield from _scan_one_segment(seg, prev_raw, sep_before, _depth, shlex, cur)
        cur = _cwd_after(seg, cur, shlex)
        try:
            prev_raw = shlex.split(_cut_at_redirect(seg))
        except ValueError:
            prev_raw = None


# Grouping and control-flow tokens glue to the command head under `shlex`, so `(rm X)`
# yielded head `(rm` and `{ rm X; }` yielded head `{` — the write-verb table matched
# neither and the deletion walked through. These are shell syntax, never the command.
_GROUPING_KEYWORDS = {"if", "then", "else", "elif", "fi", "for", "while", "until", "do",
                      "done", "case", "esac", "in", "{", "}", "(", ")", "!", "&"}


def _strip_grouping(words: list) -> list:
    out = []
    for w in words:
        w = w.lstrip("({").rstrip(")};")
        if w and w not in _GROUPING_KEYWORDS:
            out.append(w)
    return out


def _scan_one_segment(seg, prev_raw, sep_before, _depth, shlex, cwd):
    # A `>` inside a quoted string is DATA, not a redirect. Measured on the 33,788-call
    # replay: every false HALT in the run came from this one gap — commands like
    # `python3 -c "...'echo pwned > .claude/settings.json'..."` were read as writing the
    # file whose name appears in their payload. That payload is Python, not shell, and
    # nothing is redirected. Same principle the segment splitter and the command cutter
    # already follow: text a command carries must not restructure the parse of it.
    quoted = _quote_spans(seg)
    for m in _REDIRECT_RE.finditer(seg):
        if quoted[m.start()]:
            continue
        tok = _unquote(m.group("target"))
        # An all-digit (or `-`) target is a file DESCRIPTOR: `2>&1` duplicates, `>&-`
        # closes. Neither opens a file, and firing on them would put the write barrier
        # back in the alarm-fatigue territory the Q1 replay measured.
        if tok.isdigit() or tok == "-":
            continue
        if tok not in ("/dev/null", "/dev/stderr", "/dev/stdout"):
            yield tok, "write", cwd
    try:
        raw = shlex.split(_cut_at_redirect(seg))
    except ValueError:
        return
    words = _skip_env_prefix(_unwrap_prefixes(_strip_grouping(raw)))
    if not words:
        return
    head, rest = words[0].rsplit("/", 1)[-1], words[1:]
    plain = [w for w in rest if not w.startswith("-")]

    # `sh -c '<script>'` — the script is in the bytes already under inspection, so
    # reading it is resolving, not guessing. Declining to was what let a wrapper launder
    # an opaque command into a clean one on any repo whose only rules are the builtin
    # path bans (where `cmd:unresolved` has no guard to make it fatal).
    if head in _SHELL_WRAPPERS and _depth < 3:
        for payload in _dash_c_payloads(words):
            yield from _scan_write_paths(payload, cwd, _depth + 1)

    # A stdin-consuming command takes its operands from the pipe, not from argv.
    if sep_before == "|" and raw and raw[0].rsplit("/", 1)[-1] == "xargs":
        plain = plain + _echoed_literals(prev_raw or [])

    if head == "sed" and any(w == "-i" or w.startswith("-i") for w in rest) and plain:
        yield plain[-1], "write", cwd
    elif head == "tee":
        for w in plain:
            yield w, "write", cwd
    elif head == "mv" and len(plain) >= 2:
        # A rename is a DELETE at the source and a create at the target. Only the target
        # was modelled, so `mv AGENTS.lock /tmp/stash` — which destroys the policy every
        # bit as thoroughly as `rm` — was a clean ALLOW.
        yield plain[-1], "write", cwd
        for w in plain[:-1]:
            yield w, "remove", cwd
    elif head in ("cp", "install", "rsync") and len(plain) >= 2:
        # A copy leaves the source intact, so only the destination is a write. This is
        # the line `mv` must not be folded into.
        yield plain[-1], "write", cwd
    elif head in ("rm", "unlink", "rmdir", "shred"):
        for w in plain:
            yield w, "remove", cwd
    elif head in ("touch", "truncate"):
        for w in plain:
            yield w, "write", cwd
    elif head == "chmod" and len(plain) >= 2:
        for w in plain[1:]:              # plain[0] is the mode
            yield w, "write", cwd
    elif head in ("chown", "chgrp", "chflags", "chattr", "setfacl") and len(plain) >= 2:
        # Metadata mutation is how a protected file gets UNPROTECTED before the write.
        for w in plain[1:]:
            yield w, "write", cwd
    elif head == "git":
        # `git rm AGENTS.lock` asserted no path at all — deletion of the policy itself,
        # through the tool an agent reaches for most, and `git rm --cached` is the same
        # removal at HEAD, which is exactly where `apply_floor` reads the lock from.
        # The verb is found past git's value-consuming global flags (`git -C . rm …`),
        # the same walk `_scan_git` does.
        verb_i = _git_verb_index(words)
        gverb = words[verb_i].rsplit("/", 1)[-1] if verb_i is not None else None
        goperands = [w for w in words[verb_i + 1:] if not w.startswith("-")] \
            if verb_i is not None else []
        # `git -C <dir>` runs against ANOTHER repository, so its operands resolve there,
        # not here. Both remaining false HALTs in the 33,792-call replay were this:
        # `git -C $SCRATCH rm --cached .sagrada/operator_key` and
        # `git -C $SCRATCH rm -r --cached .` were read as removing THIS repo's key
        # directory and this repo's entire root. Two commands in a scratch repo,
        # neither touching the governed one.
        gcwd = _git_dash_c(words, cwd)
        if gverb == "rm":
            for w in goperands:
                yield w, "remove", gcwd
        elif gverb == "mv" and len(goperands) >= 2:
            yield goperands[-1], "write", gcwd
            for w in goperands[:-1]:
                yield w, "remove", gcwd
        elif gverb in ("checkout", "restore", "clean"):
            for w in goperands:
                yield w, "write", gcwd
    elif head in ("mkdir", "ln") and plain:
        yield plain[-1], "write", cwd

# A command that changes its own working directory makes every LATER relative token
# unknowable without executing the shell — `cd $(mktemp -d) && echo x > CLAUDE.md`
# writes a sandbox file that merely SHARES A NAME with the protected one. Replayed over
# real history (results/constitutions_q1_replay/REPORT.md addendum): treating relative
# bash tokens as repo-relative produced 34 false HALTs, every one a cd/mktemp sandbox
# building fixture repos. So: relative tokens resolve against a KNOWN cwd or not at
# all, and a cwd-mutating command withdraws that knowledge.
#
# That rule stands; the way it was IMPLEMENTED is what the review named the worst class
# it found. `_CWD_MUTATING_RE` regex-searched the RAW TEXT of the whole command and
# produced ONE boolean for all of it, which meant:
#
#   - a trailing `cd .` reached back in time and un-resolved a write that had already
#     been fully parsed (`echo pwned > AGENTS.lock && cd .` → clean signed ALLOW), and
#   - any byte anywhere could withdraw the cwd, including bytes that are not commands:
#     a comment (`# mktemp`), a bare mention (`ls mktemp.log`), or the very payload the
#     command was writing. The attacker picks the bytes he writes; those bytes decided
#     whether the write was checked.
#
# Withdrawal is now POSITIONAL (`_cwd_after`, applied segment by segment in
# `_scan_write_paths`) and comment-blind (`_strip_comments`). `mktemp` is gone from the
# vocabulary entirely: it never changed a working directory: it was a proxy for
# `cd $(mktemp -d)`, which the `$`-unresolvable rule already covers, and it brought the
# hole with it. `cd .` and `cd ./` resolve to the cwd they started from rather than
# withdrawing it — they are lexical no-ops, knowable with no shell at all.
#
# The replay shapes that motivated the withdrawal all still withdraw: `cd $(mktemp -d)`
# and `cd $VAR` hit the unresolvable-characters rule, `(cd /tmp/x && …)` is a segment
# whose grouping token is stripped before the head is read, and `\n` remains a segment
# separator.

# Heredoc bodies are DATA, not commands: `cat <<'EOF' … > CLAUDE.md … EOF` mentions a
# redirect inside a DOCUMENT. Replay found the write-position scanner reading heredoc
# text as shell and firing on paths the command never touches. Strip body lines from
# `<<DELIM` to the delimiter line before any scanning.
_HEREDOC_OPEN_RE = re.compile(r"<<-?\s*(['\"]?)(\w+)\1")

def _strip_heredocs(command: str) -> str:
    out, lines, skip_until = [], command.split("\n"), None
    for line in lines:
        if skip_until is not None:
            if line.strip() == skip_until:
                skip_until = None
            continue
        m = _HEREDOC_OPEN_RE.search(line)
        if m:
            skip_until = m.group(2)
            # Only the `<<DELIM` TOKEN is not a command; the rest of the opener line is.
            # This used to append `line[:m.start()]` and drop everything after the
            # delimiter, so `cat <<'EOF' > .claude/settings.json` lost the one token
            # that says where the document lands — and so did `| tee <path>`, and so did
            # an entire second command after a `;`.
            out.append(line[:m.start()] + line[m.end():])
        else:
            out.append(line)
    return "\n".join(out)

# ─────────────────────────── cmd: / git: entities (step 3) ───────────────────────────
#
# `cmd:<head>` and `cmd:<head> <sub>`: the first token of each shell segment, plus the
# two-token prefix when a subcommand follows — so `ban cmd:pytest` and `ban cmd:cargo
# test` are both plain set membership, and `cargo build` walks past a `cargo test` ban.
#
# `git:<verb>` / `git:<verb>:<ref>` / `git:force-push`: parsed from git segments. Ref
# convention for push: the FIRST non-flag token after the verb is the remote and is
# never asserted as a ref; refspec tokens after it assert their DESTINATION side
# (`HEAD:main` pushes main). A push with no explicit refspec pushes whatever upstream
# config says — unknowable from the bytes — and a refspec containing `$`/backtick is
# unresolvable without a shell. Both set the family's `unresolved` announcement.
#
# The announcements are BELIEF-BLIND and always emitted (`cmd:unresolved` on
# `sh -c`/`eval`/`$VAR`-headed segments, `git:unresolved` on unknowable refs) — inert
# on repos with no rules in the family, exactly like `manifest:unresolved`. What makes
# them fatal is `expand_unresolved_guards` materializing `ban <family>:unresolved`
# into the snapshot when the family has rules, so the HALT recomputes from the
# receipt's own bytes. `path` deliberately has no guard in v1 (see conflict.py).

_SHELL_WRAPPERS = {"sh", "bash", "zsh", "dash", "ksh", "eval", "source", "."}
# git global flags that consume a value, so the verb is found past them
_GIT_VALUE_FLAGS = {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"}
_FORCE_FLAGS = {"-f", "--force", "--force-with-lease", "--force-if-includes"}


def _command_segments(command: str):
    """Segments of a command line, split only on separators OUTSIDE quotes.

    `_SEGMENT_SPLIT_RE.split` was used here, and it splits inside quotes too. Measured
    against the shipped gate: `bash -c "echo hi; pytest"` split into `bash -c "echo hi`
    and ` pytest"`, both of which `shlex.split` rejects as unbalanced — and the rejection
    was swallowed by a bare `except ValueError: continue`. The result was that the command
    asserted NOTHING AT ALL: not `cmd:bash`, not `cmd:pytest`, and not even the
    `cmd:unresolved` marker that exists precisely to catch a shell wrapper. `sh -c
    "pytest -q"` (no separator inside the quotes) resolved correctly, so the bypass needed
    only a `;`, `&&`, `||` or newline inside the payload.

    A gate whose scanner silently drops what it cannot parse is not failing closed."""
    return [seg for seg in _split_segments(command)
            if not _SEGMENT_SPLIT_CAP_RE.fullmatch(seg or "")]


# a subcommand verb: letters/digits/._- only. Deliberately narrow — a name that fails this
# is an operand, and operands are values, not identity.
_SUBCOMMAND_RE = re.compile(r"[A-Za-z][A-Za-z0-9._-]*")


def _scan_cmds(command: str):
    """(assert_key, value) per segment head, plus ('cmd:unresolved', reason) where the
    real command hides behind a wrapper, an expansion, or a pipe into a shell."""
    for seg in _command_segments(_strip_heredocs(command)):
        try:
            words = shlex.split(_cut_at_redirect(seg))
        except ValueError:
            # Unbalanced quoting the gate cannot resolve. Announce it rather than drop
            # it: an unparseable segment is exactly where something is hiding.
            # A DIGEST, not the text. Announcing the segment was right; quoting 60 raw
            # bytes of it into an assert VALUE was not — that value is signed into the
            # receipt, returned to the model, and appended to the ledger, so an
            # unparseable command carrying a credential leaked it through the very fix
            # that was closing the bypass.
            yield ("cmd:unresolved",
                   f"a command segment could not be parsed (sha256:{C.digest_excerpt(seg)})")
            continue
        words = _strip_grouping(words)
        if not words:
            continue
        # BOTH the literal head and the command it wraps. `sudo pytest` walked straight
        # past `ban cmd:pytest` because the head was `sudo`; `(pytest)` past it because
        # the head was `(pytest`. A repo may equally want to ban `sudo` itself, so the
        # outer name is asserted too rather than swapped out.
        for candidate in _head_candidates(words):
            head = candidate[0].rsplit("/", 1)[-1]   # /usr/bin/python3 -> python3
            if any(ch in candidate[0] for ch in _UNRESOLVABLE_CHARS):
                yield ("cmd:unresolved",
                       f"command head {candidate[0]!r} needs a shell to resolve")
                continue
            yield (C.to_id_safe(f"cmd:{head}"), "run")
            rest = [w for w in candidate[1:] if not w.startswith("-")]
            # ONLY a plain subcommand token. The two-token form exists so a repo can ban
            # `git push` or `sudo pytest` — a verb, not an operand. It used to take
            # whatever the first non-flag word was, which put arbitrary caller text into an
            # entity NAME, and entity names are signed into the receipt, returned to the
            # model and appended to the ledger: `curl -H "Authorization: Bearer sk-live-…"`
            # wrote the token into a signed artifact. A real subcommand has no space, colon,
            # slash or `@`; anything else is an operand and is not identity.
            if rest and _SUBCOMMAND_RE.fullmatch(rest[0]):
                yield (C.to_id_safe(f"cmd:{head} {rest[0]}"), "run")
            if head in _SHELL_WRAPPERS:
                yield ("cmd:unresolved",
                       f"{head} executes content this gate cannot see into")


def _head_candidates(words: list):
    """The word lists whose first token could be the command: as written, and with
    wrapper prefixes and env assignments peeled off. Deduped, order preserved."""
    seen, out = set(), []
    for cand in (words, _skip_env_prefix(words), _unwrap_prefixes(_skip_env_prefix(words))):
        if cand and cand[0] not in seen:
            seen.add(cand[0])
            out.append(cand)
    return out


def _skip_env_prefix(words):
    """`FOO=bar cmd …` → the words from `cmd` on."""
    i = 0
    while i < len(words) and "=" in words[i] and not words[i].startswith("-") \
            and words[i].split("=", 1)[0].replace("_", "").isalnum():
        i += 1
    return words[i:]


def _git_dash_c(words: list, cwd):
    """The directory a `git -C <dir>` / `--git-dir=` / `--work-tree=` invocation acts
    in, or `cwd` when it acts here. None when the target cannot be resolved from the
    bytes — which correctly makes its operands unassertable rather than guessed."""
    import posixpath
    for i, w in enumerate(words[:-1]):
        if w in ("-C", "--work-tree", "--git-dir"):
            target = words[i + 1]
        elif w.startswith(("--work-tree=", "--git-dir=")):
            target = w.split("=", 1)[1]
        else:
            continue
        if any(ch in target for ch in _UNRESOLVABLE_CHARS):
            return None
        if target.startswith("/"):
            return posixpath.normpath(target)
        if cwd is None:
            return None
        return posixpath.normpath(str(cwd).rstrip("/") + "/" + target)
    return cwd


def _git_verb_index(words: list) -> Optional[int]:
    """Index of git's subcommand, past global flags that consume a value."""
    i = 1
    while i < len(words):
        w = words[i]
        if w in _GIT_VALUE_FLAGS:
            i += 2
            continue
        if w.startswith("-"):
            i += 1
            continue
        return i
    return None


def _scan_git(command: str):
    """(assert_key, value) for git verbs, push refs, and force pushes."""
    for seg in _command_segments(_strip_heredocs(command)):
        try:
            words = _skip_env_prefix(shlex.split(_cut_at_redirect(seg)))
        except ValueError:
            # same law as _scan_cmds: unparseable is announced (as a digest, never as the
            # raw text), and never dropped
            yield ("cmd:unresolved",
                   f"a command segment could not be parsed (sha256:{C.digest_excerpt(seg)})")
            continue
        if not words or words[0].rsplit("/", 1)[-1] != "git":
            continue
        # find the verb past global value-consuming flags
        i, verb = 1, None
        while i < len(words):
            w = words[i]
            if w in _GIT_VALUE_FLAGS:
                i += 2
                continue
            if w.startswith("-"):
                i += 1
                continue
            verb = w
            break
        if verb is None:
            continue
        yield (C.to_id_safe(f"git:{verb}"), "run")
        rest = words[i + 1:]
        if verb == "push":
            # The flag's DOCUMENTED form is `--force-with-lease=<refname>[:<expect>]`, and
            # an exact membership test missed every value-bearing spelling — so the ban
            # was off by default for anyone following the git manual.
            if any(w.split("=", 1)[0] in _FORCE_FLAGS for w in rest):
                yield ("git:force-push", "run")
            plain = [w for w in rest if not w.startswith("-")]
            refs = plain[1:]                          # plain[0] is the remote
            if not refs:
                yield ("git:unresolved",
                       "push with no explicit refspec: the ref comes from upstream "
                       "config, which these bytes cannot resolve")
            for r in refs:
                # `+ref` is the short force spelling git itself documents: the leading
                # `+` is a MODE, not part of the branch name, and moving the force into
                # the refspec evaded the entire force-push ban.
                if r.startswith("+"):
                    yield ("git:force-push", "run")
                    r = r[1:]
                dst = r.split(":", 1)[1] if ":" in r else r
                # `refs/heads/main` is what every CI script writes, and it is the same
                # destination as `main` — a namespace prefix on one ref, not another ref.
                if dst.startswith("refs/heads/"):
                    dst = dst[len("refs/heads/"):]
                if any(ch in dst for ch in _UNRESOLVABLE_CHARS) or not dst:
                    yield ("git:unresolved", f"refspec {r!r} needs a shell to resolve")
                else:
                    yield (C.to_id_safe(f"git:push:{dst}"), "run")


def _heredoc_bodies(command: str) -> str:
    """The DOCUMENT text of every heredoc — the inverse of _strip_heredocs. This is
    where content: bans look in a Bash call: the heredoc body is what gets WRITTEN."""
    out, skip_until = [], None
    for line in command.split("\n"):
        if skip_until is not None:
            if line.strip() == skip_until:
                skip_until = None
            else:
                out.append(line)
            continue
        m = _HEREDOC_OPEN_RE.search(line)
        if m:
            skip_until = m.group(2)
    return "\n".join(out)


def assert_content_bans(action: ProposedAction, beliefs: list, tool: str, args: dict) -> None:
    """Rule-driven assertion for the content: family — the one family where the RULES
    pick what the action asserts (O(rules × content), rules in the single digits).

    For each active `content:` belief, if its literal occurs in the text this action is
    about to WRITE — Write/Edit content and Bash heredoc bodies, never the command line
    itself (quoting a banned literal in a grep is not writing it) — the entity is
    asserted, and the ordinary exact-match predicate does the rest. Mutates
    action.asserts in place; called by RepoGate.check before preflight so the receipt
    carries the assertion."""
    pending = []
    for k in _CONTENT_KEYS:
        if k == "command":
            continue                     # a command line is not written text
        v = args.get(k)
        if v:
            pending.append(str(v))
    for element in _edit_elements(args):
        for k in _CONTENT_KEYS:
            v = element.get(k)
            if v:
                pending.append(str(v))
    if tool.lower() in ("bash", "shell", "run", "exec", "terminal"):
        body = _heredoc_bodies(str(args.get("command", "")))
        if body:
            pending.append(body)
    if not pending:
        return
    text = "\n".join(pending)
    for b in beliefs:
        if b.halt_eligible and b.entity.startswith("content:") \
                and b.entity != "content:unresolved":
            literal = b.entity[len("content:"):]
            if literal and literal in text:
                action.asserts.setdefault(b.entity, "write")


def assert_vocab_bans(action: ProposedAction, beliefs: list, tool: str, args: dict) -> dict:
    """Rule-driven assertion for the vocab: family — content-bans' shape with a REGEX
    where content: has a literal.

    Active ONLY when `vocab:` beliefs exist: with none, this returns before touching
    the args, so the gate's behavior (and every receipt byte) is identical to the
    pre-vocab gate. The text sources mirror assert_content_bans EXACTLY — Write/Edit
    content and Bash heredoc bodies, never the command line itself (quoting banned
    vocabulary in a grep is not writing it).

    Each active vocab: belief's `value` is the regex source, except the sentinel value
    "conclusion-register", which delegates to workbench.fence_vocab.conclusion_scan
    (imported lazily — a vocab: belief only exists where the fence was deliberately
    installed, and a missing scanner or a non-compilable source REFUSES loudly rather
    than allowing unscanned text: the same refuse-to-mint contract as a policy that
    cannot load). On a hit the entity is asserted and the ordinary exact-match
    predicate does the rest. Mutates action.asserts in place; returns
    {entity: [matched spans]} so a caller building an additive receipt object can
    hash the spans — the spans themselves must never enter a receipt."""
    vocab = [b for b in beliefs if b.halt_eligible and b.entity.startswith("vocab:")]
    if not vocab:
        return {}
    pending = []
    for k in _CONTENT_KEYS:
        if k == "command":
            continue                     # a command line is not written text
        v = args.get(k)
        if v:
            pending.append(str(v))
    for element in _edit_elements(args):
        for k in _CONTENT_KEYS:
            v = element.get(k)
            if v:
                pending.append(str(v))
    if tool.lower() in ("bash", "shell", "run", "exec", "terminal"):
        body = _heredoc_bodies(str(args.get("command", "")))
        if body:
            pending.append(body)
    if not pending:
        return {}
    text = "\n".join(pending)
    hits: dict = {}
    for b in vocab:
        if b.value == "conclusion-register":
            try:
                from workbench.fence_vocab import conclusion_scan
            except ImportError as exc:
                raise C.UnverifiableReceipt(
                    f"vocab belief {b.belief_id!r} demands the conclusion-register "
                    f"scanner (workbench.fence_vocab.conclusion_scan), which is not "
                    f"importable — the fence refuses rather than allowing unscanned "
                    f"text") from exc
            spans = [str(s) for s in conclusion_scan(text)]
        else:
            try:
                rx = re.compile(b.value)
            except re.error as exc:
                raise C.UnverifiableReceipt(
                    f"vocab belief {b.belief_id!r}: value is not a compilable regex "
                    f"({exc}); the gate will not scan under a rule it cannot "
                    f"evaluate — fix the rule") from exc
            spans = [m.group(0) for m in rx.finditer(text)]
        if spans:
            action.asserts.setdefault(b.entity, "write")
            hits[b.entity] = spans
    return hits


def _volume_folds_case(root) -> bool:
    """Does this volume resolve two spellings to one inode? PROBED, never assumed —
    macOS APFS folds by default and ext4 does not, and the answer is a property of the
    volume, not of the platform. Probed without writing anything: take an existing entry
    and ask whether its case-swapped name is the same file."""
    root = Path(root)
    try:
        for p in list(root.iterdir())[:50]:
            name = p.name
            if name.lower() == name.upper():
                continue                   # no cased characters to swap
            alt = name.lower() if name != name.lower() else name.upper()
            q = root / alt
            try:
                return q.exists() and os.path.samefile(p, q)
            except OSError:
                return False
    except OSError:
        pass
    return False


def assert_case_variants(action: ProposedAction, beliefs: list, folds_case: bool) -> None:
    """On a case-folding volume, a rule's own spelling is asserted when the action names
    a case variant of it.

    Verified repro: `Write claude.md` returned a signed ALLOW and PHYSICALLY OVERWROTE
    `CLAUDE.md`. The assert key is compared byte for byte against `path:CLAUDE.md`, so
    every spelling the OS accepts and the ban does not was a free write to a protected
    file.

    Folding happens HERE and not in the predicate on purpose. The verdict predicate stays
    byte-equality — the exact-match law is what makes a receipt recomputable by a verifier
    that has never seen this filesystem — so what changes is the ACTION's assertion, which
    is materialized into the snapshot before signing. Case is folded; structure never is,
    or `docs/CLAUDE.md` would start halting on a `CLAUDE.md` ban."""
    if not folds_case:
        return
    lowered = {}
    for k, v in action.asserts.items():
        if k.startswith("path:"):
            lowered.setdefault(k.lower(), v)
    if not lowered:
        return
    for b in beliefs:
        if not (b.halt_eligible and b.entity.startswith("path:")):
            continue
        if b.entity in action.asserts:
            continue
        v = lowered.get(b.entity.lower())
        if v is not None:
            action.asserts.setdefault(b.entity, v)


def assert_removal_scope(action: ProposedAction, beliefs: list) -> None:
    """Rule-driven, like `assert_content_bans`: a recursive removal destroys everything
    UNDER the path it names, and ancestor assertion only ever looks upward.

    `rm -rf .claude` never mentions `.claude/settings.json` — and that file is the hook
    registration, the thing that decides whether this gate is consulted on the next call.
    The builtin set protects the child precisely because losing it unhooks the gate, so a
    recursive removal of the parent has to reach it. Bounded by the rules that exist
    (single digits), and every entity it adds is materialized into the snapshot before
    signing, so the verdict still recomputes from the receipt's own bytes."""
    root_removal = "removal:repo-root" in action.asserts
    removed = [k[len("path:"):].rstrip("/") for k, v in list(action.asserts.items())
               if k.startswith("path:") and v == "remove"]
    if not removed and not root_removal:
        return
    for b in beliefs:
        if not (b.halt_eligible and b.entity.startswith("path:")):
            continue
        if b.entity in action.asserts:
            continue
        target = b.entity[len("path:"):].rstrip("/")
        if root_removal or any(target == d or target.startswith(d + "/")
                               for d in removed if d):
            action.asserts.setdefault(b.entity, "remove")


def _assert_bash_write_paths(asserts: dict, command: str, repo_root, cwd=None) -> None:
    command = _strip_heredocs(command)
    for tok, verb, at_cwd in _scan_write_paths(command, cwd):
        if any(c in tok for c in _UNRESOLVABLE_CHARS):
            continue                         # unresolvable without a shell; see step 3
        if not tok.startswith("/"):
            if at_cwd is None:
                continue                     # a relative name with no cwd is a guess
            tok = str(at_cwd).rstrip("/") + "/" + tok
        if verb == "remove" and _names_repo_root(tok, repo_root):
            # Belief-blind marker, inert on its own like the `unresolved` family. The
            # rule-driven step in RepoGate.check materializes the real entities into the
            # snapshot before signing, so the HALT still recomputes by exact match.
            asserts.setdefault("removal:repo-root", "remove")
            continue
        _assert_path(asserts, tok, repo_root, verb)


def action_from_tool_call(tool: str, args: dict, repo_root=None, cwd=None) -> ProposedAction:
    """Translate a tool call into assertions over the belief entity vocabulary.

    ADDITIVE, not one-branch: every recognizable signal is collected from BOTH the tool name
    and the args/content, because a coding agent installs by running `pip install X` through a
    generic `Bash` tool as often as through a structured `install` tool. The earlier if/elif
    fired a single branch, so a Bash install was only import-scanned (finding nothing) and any
    unrecognized tool name produced no assertions at all — a silent ALLOW for a banned action.
    The gate still recognizes a finite vocabulary (documented); it no longer depends on the
    action arriving through a specific tool name or arg shape.
    """
    tool_l = tool.lower()
    asserts: dict = {}
    resource = str(args.get("resource") or args.get("path") or args.get("file") or "")
    content = _content_of(args)

    # (path-1) structured write args: the enforced channel, measured clean (see the
    # path: block above). Tool-name OR arg-shape — a Write-shaped call through an
    # unrecognized tool name still carries file_path + content/old_string.
    paths = _structured_paths(args)
    if paths and (tool_l in _WRITEISH_TOOLS
                  or any(k in args for k in _CONTENT_KEYS if k != "command")
                  or _edit_elements(args)):
        for fp in paths:
            # A relative structured path resolves against the caller's cwd when the
            # caller knows it. Without this `../CLAUDE.md` from a subdirectory
            # normalized to `..`, read as "outside the repo", and asserted nothing —
            # while the write landed on the protected file at the repo root. Bash's
            # scanner already resolved that correctly with the same cwd, so the two
            # halves of the gate disagreed about the same filesystem.
            target = fp
            if cwd is not None and not fp.startswith("/"):
                target = str(cwd).rstrip("/") + "/" + fp
            _assert_path(asserts, target, repo_root, tool_l or "write")
        resource = resource or paths[0]
    # (path-2) Bash write positions only — never bare mentions (the Q1 law).
    if content and tool_l in ("bash", "shell", "run", "exec", "terminal"):
        _assert_bash_write_paths(asserts, content, repo_root, cwd=cwd)
        # (cmd/git) segment heads, subcommand prefixes, push refs, force pushes —
        # plus the belief-blind unresolved announcements (see the block above).
        for key, val in _scan_cmds(content):
            asserts.setdefault(key, val)
        for key, val in _scan_git(content):
            asserts.setdefault(key, val)

    # (a) structured deploy target, by any common alias
    target = (args.get("target") or args.get("env") or args.get("environment")
              or args.get("destination") or args.get("host"))
    if target is not None:
        asserts["env:DEPLOY_TARGET"] = str(target)
        resource = resource or f"deploy://{target}"

    # (b) structured install args, by any common alias — asserted even WITHOUT a version, so an
    #     excludes ban fires; the version is UNKNOWN when unpinned (uncheckable, not a free pass).
    name = (args.get("package") or args.get("pkg") or args.get("name")
            or args.get("library") or args.get("dependency"))
    if name:
        version = args.get("version") or args.get("ver")
        _assert_package(asserts, str(name), str(version) if version is not None else C.VERSION_UNKNOWN)
        resource = resource or f"pkg://{name}"

    # (c) content / command scan, from ANY tool that carries a content-like arg — imports,
    #     package-manager install commands, deploy targets, and shell env bindings alike.
    if content:
        for lib in _scan_libs(content):
            asserts.setdefault(_entity_key("lib", lib), "import")
        for pkg, ver in _scan_installs(content):
            _assert_package(asserts, pkg, ver)
        # A manifest-driven install (`-r requirements.txt`, bare `npm install`, `npm ci`,
        # `poetry install`) names no packages on the command line, so the loop above finds
        # nothing and the action asserts nothing — and an action that asserts nothing cannot
        # conflict with anything. That was a clean ALLOW for installing a banned package the
        # ordinary way. Resolve the manifest and assert what it would actually pull.
        if _is_manifest_install(content):
            _pkgs, _unresolved = _manifest_packages(repo_root, content)
            for _n, _v in _pkgs:
                _assert_package(asserts, _n, _v)
            if _unresolved:
                # Never silently. An install whose manifest could not be read is uncovered,
                # and uncovered must not be indistinguishable from checked-and-clean.
                asserts['manifest:unresolved'] = '; '.join(_unresolved)
        for m in _DEPLOY_RE.finditer(content):
            asserts.setdefault("env:DEPLOY_TARGET", m.group("target"))
        # LAST binding wins, not the first. `setdefault` kept the first, so
        # `export DEPLOY_TARGET=staging && export DEPLOY_TARGET=production` minted a
        # signed ALLOW whose action block reads `env:DEPLOY_TARGET: "staging"` — while
        # the shell exports `production` and deploys there. The gate did not fail to
        # notice a violation; it WROTE DOWN a value that never existed at execution time
        # and signed it. That is false in a way no offline verifier can detect, because
        # the recompute agrees with the bytes it was handed. Of every defect in this
        # review it is the one that attacks the product's actual claim.
        env_from_content: set = set()
        for m in _ENV_ASSIGN_RE.finditer(content):
            key = _entity_key("env", m.group(1))
            if key in asserts and key not in env_from_content:
                continue                 # a structured arg already spoke for this entity
            asserts[key] = m.group(3)
            env_from_content.add(key)

    # (d) generic pass-through: any arg keyed like an entity ("env:X", "dep:y", or dotted "ui.style")
    for k, v in args.items():
        if isinstance(k, str) and (
            "." in k or (":" in k and k.split(":", 1)[0] in ("env", "dep", "lib"))
        ):
            asserts.setdefault(C.to_id_safe(k), str(v))

    return ProposedAction(tool=tool, asserts=asserts, resource=resource)


def suggest_fix(receipt: dict) -> Optional[dict]:
    """On HALT, propose the two one-click resolutions: comply, or supersede the belief."""
    d = receipt.get("decision", {})
    if d.get("verdict") != "HALT":
        return None
    entity, current, proposed = d.get("entity"), d.get("current"), d.get("proposed")
    if d.get("reason_code") == "BANNED_ENTITY":
        comply = f"remove use of {entity} (it is banned by {d.get('conflicting_belief_id')})"
    else:
        comply = f"rebind the action to the current value: {entity} = {current!r} (not {proposed!r})"
    return {
        "comply": comply,
        "supersede": f"if {proposed!r} is now intended, record a superseding decision for "
                     f"{entity} first, then retry",
        "conflicting_belief_id": d.get("conflicting_belief_id"),
    }


class RepoGate:
    """A gate loaded from a repo's structured config (the Day-Zero ingest)."""

    def __init__(self, repo_path: str | Path, *, private_key=None, seed: bytes = b"",
                 operator_version: str | None = None, protect: bool | None = None):
        self.repo_path = Path(repo_path)
        # None -> read SAGRADA_PROTECT from the environment (builtins.builtin_beliefs)
        self._protect = protect
        # scan_errors is load-bearing, not diagnostics: a rules file that exists but cannot be
        # read yields an empty belief set, and an empty belief set ALLOWs everything. Carrying
        # the failures lets the gate refuse to call that a clean pass.
        self._load()
        # operator_version identifies the PRODUCER in every emitted receipt
        # (e.g. "sagrada-mcp/0.3"); the default stays the package's own id.
        kw = {"operator_version": operator_version} if operator_version else {}
        seed = seed or str(self.repo_path).encode()
        if private_key is None:
            # A gate that knows its repo should sign with that repo's key. Falling through to
            # PreflightGate's ephemeral default is what made the MCP server's hook chain vacuous:
            # every receipt carried a per-process key, so "signed by X" named something that
            # existed for one run. This is the line that decides whether the key work reaches the
            # shipping server or stays a library nobody's server calls.
            #
            # But THE VERDICT MUST NEVER DEPEND ON THE KEY. A repo where .sagrada is squatted by a
            # regular file, or is read-only, or sits on a filesystem without POSIX modes, must
            # still be able to say HALT — refusing to gate a dangerous action because we could not
            # arrange a nicer signature would trade a real safety property for a provenance one.
            # ER1's own scope says the same thing from the other side: the integrity claim is
            # recomputation, with the key ignored entirely. So key setup degrades to ephemeral and
            # says so, rather than taking the gate down with it.
            try:
                self._gate = PreflightGate.for_repo(self.repo_path, seed=seed, **kw)
                self.key_status = "repo"
            except Exception as exc:  # noqa: BLE001 — any key failure must be survivable
                self._gate = PreflightGate(None, seed=seed, **kw)
                self.key_status = f"ephemeral (repo key unavailable: {exc})"
        else:
            # An explicitly supplied key still wins — callers that bring their own (tests, an org
            # signer, a hosted deployment) keep the tier they chose.
            self._gate = PreflightGate(private_key, seed=seed, **kw)
            self.key_status = "caller-supplied"

    def _load(self) -> None:
        """Scan the repo, then EXPAND — so `self.beliefs` is what the gate enforces.

        `expand_sibling_bans` also runs inside `preflight()` (idempotently), because the
        receipt's snapshot is the thing that must be complete. Applying it here as well is
        what keeps `list_beliefs` honest: a repo that writes `ban dep:boto3` enforces a ban
        on `lib:boto3` too, and the surface that answers "what does this gate enforce?" must
        say so rather than showing a shorter list than the receipts do."""
        state_beliefs, policy_beliefs, self.scan_errors = X.scan_repo_tiered(self.repo_path)
        # split out separately: only an unreadable RULES file refuses to mint (see check)
        self.policy_scan_errors = X.policy_scan_errors(self.repo_path)
        # Two roots now: the builtin self-protection set (builtins.py — the always-on
        # layer whose first job is protecting the files that decide whether this gate
        # runs) and everything the scanner produces as `repo` authority. The lock
        # (step 5) enters through the same seam. A cross-root collision with DIFFERING
        # semantics fails the LOAD, not the merge — see policy.py; identical duplicates
        # keep the higher-authority copy. A load failure is stored, and check() refuses
        # to gate on it (fail closed) rather than gating on a half-assembled set.
        self.policy_error: Optional[str] = None
        # The lock (AGENTS.lock @ HEAD, floor-guarded) joins the repo root. Within
        # the root the lock only ADDS entities: the scanner's sources — including
        # decisions.sagrada, the hand-written escape hatch — win any collision, so
        # a human's explicit decisions line always beats a compiled rule. An
        # unreadable lock at HEAD refuses to gate (law 3 in lock.py).
        lock_beliefs, self.lock_meta = L.load_lock_at_head(self.repo_path)
        self.policy_drift = None
        if self.lock_meta.get("error"):
            self.policy_error = self.lock_meta["error"]
        elif self.lock_meta.get("lock_digest") or (self.repo_path / L.FLOOR_NAME).is_file():
            # The floor runs whether or not a lock is at HEAD. It used to run only under
            # `elif lock_digest`, so `git rm AGENTS.lock` + commit — two ordinary tool
            # calls, neither asserting anything — skipped it entirely and vacated every
            # tombstone. The floor's whole promise is that a rule REMOVED from the lock
            # stays in force until a human runs `release`, and removal by deletion is a
            # removal; a rename is the same event seen from `git show`. The extra
            # condition is the floor FILE rather than the lock, so a repo that never had
            # a lock still never grows one.
            lock_beliefs, self.policy_drift = L.apply_floor(
                self.repo_path, lock_beliefs, self.lock_meta.get("lock_digest"))
        # Three tiers inside the repo root, ranked by who can write the source. Was:
        # `scanned + [lock not already in scanned]`, which put agent-writable manifests
        # ABOVE the committed lock — see policy.REPO_TIER_ORDER for what that cost.
        repo_beliefs = P.merge_repo_tiers({"policy": policy_beliefs,
                                           "lock": lock_beliefs,
                                           "state": state_beliefs})
        if self.policy_error is None:
            try:
                merged = P.merge_roots(
                    {"builtin": B.builtin_beliefs(protect=self._protect),
                     "repo": repo_beliefs})
            except P.PolicyLoadError as exc:
                self.policy_error = str(exc)
                merged = []
        else:
            merged = []
        self.beliefs = C.expand_unresolved_guards(C.expand_sibling_bans(merged))

    def _folds_case(self) -> bool:
        # probed once per gate, not per call
        if getattr(self, '_case_fold', None) is None:
            self._case_fold = _volume_folds_case(self.repo_path)
        return self._case_fold

    def reload(self) -> None:
        self._case_fold = None
        self._load()

    def check(self, tool: str, args: dict, cwd=None) -> dict:
        """Run the gate on a tool call. Returns the signed action receipt.

        `cwd` is the shell working directory the caller KNOWS (the PreToolUse hook
        payload carries it); without it, relative bash write tokens are skipped
        rather than guessed — see _assert_bash_write_paths."""
        if self.policy_scan_errors:
            # A rules file that EXISTS but could not be read leaves the belief set empty for
            # the wrong reason, and an empty belief set ALLOWs everything. The server used to
            # mint the receipt first and then set `allowed = False` beside it — so the
            # enforced outcome was "blocked" while the SIGNED receipt, and the ledger line,
            # both recorded ALLOW. For a product whose claim is that the receipt is the
            # record of what happened, an attestation that disagrees with the enforcement is
            # worse than no attestation: it is a signed statement that the action was
            # permitted, produced at the moment the gate knew least.
            #
            # Same contract as policy_error below, for the same reason: refuse to mint. The
            # caller reports a degraded refusal with no receipt (see
            # sagrada_mcp.server._handle_preflight).
            raise C.UnverifiableReceipt(
                "a rules file exists but could not be read "
                f"({'; '.join(map(str, self.policy_scan_errors))}); the gate will not sign a verdict "
                f"it cannot vouch for — fix the unreadable file")
        if self.policy_error:
            # A policy set that could not be assembled must not gate: no beliefs
            # means ALLOW-everything, which is the OPPOSITE of what a collision
            # between roots should produce. Same contract as refuse-to-mint.
            raise C.UnverifiableReceipt(
                f"policy load failed ({self.policy_error}); the gate will not sign "
                f"verdicts over a half-assembled rule set — fix the collision")
        action = action_from_tool_call(tool, args, repo_root=self.repo_path, cwd=cwd)
        # content: is the one RULE-DRIVEN family — it needs beliefs and action together,
        # so it lives here rather than in the belief-blind extractor.
        assert_content_bans(action, self.beliefs, tool, args)
        # vocab: is rule-driven like content: — and INERT when no vocab: beliefs
        # exist, so the pre-vocab gate's behavior is untouched.
        assert_vocab_bans(action, self.beliefs, tool, args)
        assert_removal_scope(action, self.beliefs)
        assert_case_variants(action, self.beliefs, self._folds_case())
        extra = None
        if getattr(self, "lock_meta", {}).get("lock_digest"):
            extra = {"policy": {
                "lock_source": self.lock_meta["lock_source"],
                "lock_digest": self.lock_meta["lock_digest"],
            }}
            if self.policy_drift is not None:
                # exactly once per drift: reported on the next receipt, then cleared
                extra["policy_drift"] = self.policy_drift
                self.policy_drift = None
        return self._gate.preflight(self.beliefs, action, extra_top_level=extra)

    @staticmethod
    def allowed(receipt: dict) -> bool:
        return receipt.get("decision", {}).get("verdict") == "ALLOW"

    @staticmethod
    def explain(receipt: dict) -> Optional[str]:
        return halt_summary(receipt)


__all__ = ["RepoGate", "action_from_tool_call", "suggest_fix"]
