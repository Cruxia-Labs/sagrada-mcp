"""The tool-boundary gate — maps an agent's tool call to a ProposedAction, runs the
preflight, and (on HALT) proposes a one-click fix.

This is the reusable core the MCP server (and any other surface) wraps. The contract is
`action_from_tool_call`: it translates the tools agents actually call (deploy, install,
write/edit/run) into assertions over the same entity vocabulary the extractors emit, so a
belief from `.env`/deps/decisions can gate a real action. Everything stays local and
in-process; the only thing that leaves is the signed receipt the dev chooses to share.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from . import conflict as C
from . import extractors as X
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
    if not wanted:                       # bare `npm install` / `poetry install` / `npm ci`
        wanted = [root / n for n in _MANIFEST_FILES]

    pkgs: list[tuple[str, str]] = []
    unresolved: list[str] = []
    for f in wanted:
        if not f.is_file():
            if f.name not in _MANIFEST_FILES:      # an explicitly named file that is not there
                unresolved.append(f"{f.name}: not found")
            continue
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
                # `@scope/pkg` is a name, not a version pin — splitting on its leading @ would
                # record the package as an empty string.
                name, ver = tok, ""
            else:
                parts = _VER_SPLIT_RE.split(tok, maxsplit=1)
                name = parts[0]
                ver = parts[2] if len(parts) > 2 else ""
            name = name.strip()
            if not name:
                continue
            out.append((name, ver.strip() or C.VERSION_UNKNOWN))
    return out


def _content_of(args: dict) -> str:
    """Everything in the args that could carry code or a command, joined for scanning."""
    parts = [args.get(k) for k in ("content", "code", "command", "cmd", "script", "input")]
    return "\n".join(str(p) for p in parts if p)


def _assert_package(asserts: dict, name: str, version: str) -> None:
    """Record an install under BOTH vocabularies so a ban either way (lib: or dep:) catches it.

    The version rides on dep: (where a satisfies constraint lives); lib: only needs presence
    for an excludes ban. setdefault so an explicit import assertion is not overwritten.

    KNOWN DIVERGENCE, unresolved — see docs/PREFLIGHT_VERIFIER_DIVERGENCE.md. An unpinned
    install asserts the sentinel "unknown", which THIS predicate special-cases as "cannot be
    disproved" but the published er1-verify 1.0.0 refuses outright ("cannot evaluate >= between
    'unknown' and '>=2.0'"). Dropping the dep: assert fixes that and breaks something worse: the
    verifier's excludes check is an exact `ent in asserts` with no lib:/dep: cross-map, so a ban
    that fires here via the sibling vocabulary would recompute as ALLOW there — a HALT receipt
    that fails verification. Both encodings are wrong against 1.0.0; this one at least fails on
    ALLOWs rather than on refusals. Left as-is deliberately, and blocking publish.
    """
    asserts[f"dep:{name}"] = version
    asserts.setdefault(f"lib:{name}", "install")


def action_from_tool_call(tool: str, args: dict, repo_root=None) -> ProposedAction:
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
            asserts.setdefault(f"lib:{lib}", "import")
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
        for m in _ENV_ASSIGN_RE.finditer(content):
            asserts.setdefault(f"env:{m.group(1)}", m.group(3))

    # (d) generic pass-through: any arg keyed like an entity ("env:X", "dep:y", or dotted "ui.style")
    for k, v in args.items():
        if isinstance(k, str) and (
            "." in k or (":" in k and k.split(":", 1)[0] in ("env", "dep", "lib"))
        ):
            asserts.setdefault(k, str(v))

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
                 operator_version: str | None = None):
        self.repo_path = Path(repo_path)
        # scan_errors is load-bearing, not diagnostics: a rules file that exists but cannot be
        # read yields an empty belief set, and an empty belief set ALLOWs everything. Carrying
        # the failures lets the gate refuse to call that a clean pass.
        self.beliefs, self.scan_errors = X.scan_repo_checked(self.repo_path)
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

    def reload(self) -> None:
        self.beliefs, self.scan_errors = X.scan_repo_checked(self.repo_path)

    def check(self, tool: str, args: dict) -> dict:
        """Run the gate on a tool call. Returns the signed action receipt."""
        action = action_from_tool_call(tool, args, repo_root=self.repo_path)
        return self._gate.preflight(self.beliefs, action)

    @staticmethod
    def allowed(receipt: dict) -> bool:
        return receipt.get("decision", {}).get("verdict") == "ALLOW"

    @staticmethod
    def explain(receipt: dict) -> Optional[str]:
        return halt_summary(receipt)


__all__ = ["RepoGate", "action_from_tool_call", "suggest_fix"]
