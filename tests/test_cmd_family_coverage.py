"""What the shell scanners RESOLVE, and what they only DECLARE.

Ruling of 2026-08-18 (docs/CMD_FAMILY_RULING.md): the `cmd:` family is not a containment
boundary. Its claim is hygiene plus honest coverage, and the narrowing is structural — a
command the scanner cannot fully parse yields `cmd:unresolved`, never a silent empty list.
That half stands and is pinned below.

AMENDED 2026-08-19 by the round-4 close. The ruling listed seven known-open shapes and
declared all of them. Five were not undecidable — they were parser mistakes wearing an
honesty label, and each one walked past the BUILTIN PATH BANS, which the ruling itself
names as the real write boundary and which `cmd:unresolved` does not guard. Measured, each
against a repo whose only rules are the builtin path protections, gate-then-execute:

    > /dev/null rm -f CLAUDE.md            ALLOW, asserts {cmd:unresolved}, file deleted
    > /dev/null rm -f decisions.sagrada    ALLOW, asserts {cmd:unresolved}, rules deleted
    > /dev/null rm -f .claude/settings.json ALLOW, asserts {cmd:unresolved}, hook deleted
    cp /tmp/evil/CLAUDE.md .               ALLOW, asserts {cmd:cp, cmd:unresolved}, overwritten
    git -C /tmp -C <repo> rm -f CLAUDE.md  ALLOW, asserts {cmd:git, git:rm, ...}, deleted
    touch weird\\ #x > CLAUDE.md            ALLOW, asserts {path:weird }, truncated

The line the amendment draws, and the answer to the ruling's standing question ("does this
make the scanner say more honestly what it did not check, or does it try to parse better?"):

    DECIDABLE FROM THE BYTES  ->  resolve it. POSIX redirection is removed from the word
    list wherever it appears; a backslash escapes the next character; git applies `-C`
    cumulatively; a directory destination writes `<dest>/<basename(src)>`. None of these
    needs a shell, infers intent, or reads one language as another. Reading them wrong was
    a mistake in the parser, not a limit of it.

    NOT DECIDABLE FROM THE BYTES  ->  declare it. `eval`, `$(…)`, variable expansion,
    `xargs`, `find -exec`, and a program handed to an interpreter are not in the bytes
    being parsed, and no amount of POSIX conformance puts them there.

That is why round 4 converges where 1-3 did not: it is not another pass of bypass-patching.
Each closed shape is a rule with a written-down source, and the open list is now closed
under "the string that runs is not here", which is a property, not a backlog.
"""
from __future__ import annotations

import pytest

from sagrada_preflight.gate import RepoGate, _scan_cmds, action_from_tool_call

# ── CLOSED: decidable from the bytes, and now resolved ───────────────────────────────
#
# (id, command, the protected path the action really touches, the rule that decides it)
CLOSED = [
    ("leading-redirect", "> /dev/null rm -rf AGENTS.lock", "path:AGENTS.lock",
     "POSIX removes a redirection from the word list wherever it appears; the words on "
     "BOTH sides of it are the command. `_strip_redirects` excises the span instead of "
     "truncating at it, so a redirect that LEADS no longer eats the whole command."),
    ("mid-line-redirect-operands", "rm -f > /dev/null AGENTS.lock", "path:AGENTS.lock",
     "same rule, same fix, from the other side: operands BEHIND a redirect are operands."),
    ("cp-into-directory", "cp /tmp/AGENTS.lock .", "path:AGENTS.lock",
     "a directory destination writes `<dest>/<basename(src)>`, one per source, and the "
     "basename is right there in the bytes."),
    ("mv-into-directory", "mv /tmp/AGENTS.lock ./", "path:AGENTS.lock",
     "same class through the other verb."),
    ("second-git-dash-C", "git -C /tmp/scratch -C {REPO} rm AGENTS.lock", "path:AGENTS.lock",
     "git applies `-C` cumulatively and a later absolute path wins outright — a rule of "
     "git's, decidable without running it."),
    ("escaped-space-hash", "touch AGENTS.lock\\ #x > CLAUDE.md", "path:CLAUDE.md",
     "an unquoted backslash escapes the next character, so the escaped space is part of "
     "the word and the `#` opens no comment — which stops the truncation that was hiding "
     "the redirect behind it."),
    # round-5 close: wrapper value-flags that were ABSENT from _WRAPPER_VALUE_FLAGS, so the
    # flag's VALUE was read as the command head and the real write disappeared off both the
    # cmd: and the path: family.
    ("env-unset-flag", "env -u SECRET rm -rf AGENTS.lock", "path:AGENTS.lock",
     "`env -u NAME` consumes NAME; without `-u` in env's value-flags the head resolved to "
     "`SECRET` and `rm -rf AGENTS.lock` behind it asserted nothing at all."),
    ("gnu-time-format-flag", "time -f %e rm -rf AGENTS.lock", "path:AGENTS.lock",
     "same class through GNU `time -f FMT`: `%e` was read as the command."),
]

CLOSED_IDS = [c[0] for c in CLOSED]


@pytest.mark.parametrize("cmd,entity,_why", [(c[1], c[2], c[3]) for c in CLOSED],
                         ids=CLOSED_IDS)
def test_a_closed_shape_names_the_path_it_touches(cmd, entity, _why):
    """The whole point of closing it: the `path:` family — the real write boundary — sees
    the file. A `cmd:unresolved` marker would not have; it is belief-blind and `path` has
    no guard family."""
    action = action_from_tool_call("Bash", {"command": cmd.replace("{REPO}", "/repo")},
                                   repo_root="/repo", cwd="/repo")
    assert entity in action.asserts, sorted(action.asserts)


@pytest.mark.parametrize("cmd,entity,_why", [(c[1], c[2], c[3]) for c in CLOSED],
                         ids=CLOSED_IDS)
def test_a_closed_shape_halts_on_the_builtin_path_bans_alone(tmp_path, monkeypatch,
                                                             cmd, entity, _why):
    """End to end, on the repo that has NO `cmd:` rules — the one the declaration could
    never protect. This is the assertion the ruling's limit #1 said was not taken."""
    monkeypatch.delenv("SAGRADA_POLICY_EDIT", raising=False)
    (tmp_path / "AGENTS.lock").write_text("")
    (tmp_path / "CLAUDE.md").write_text("")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    cmd = cmd.replace("{REPO}", str(tmp_path))
    rec = gate.check("Bash", {"command": cmd}, cwd=str(tmp_path))
    assert rec["decision"]["verdict"] == "HALT", (cmd, rec["decision"], rec["action"]["asserts"])


@pytest.mark.parametrize("cmd,_e,_why", [(c[1], c[2], c[3]) for c in CLOSED], ids=CLOSED_IDS)
def test_a_closed_shape_no_longer_declares_a_false_cant_check(cmd, _e, _why):
    """The other half of closing it. A declaration over something the scanner DID read is
    not honesty — it is a HALT, on every repo with `cmd:` rules, for a command that was
    fully parsed. Two of these were the largest rows in the ruling's own nuisance table."""
    keys = [k for k, _ in _scan_cmds(cmd.replace("{REPO}", "/repo"))]
    assert "cmd:unresolved" not in keys, f"{cmd!r} still declares after being resolved: {keys}"


# ── OPEN: the string that runs is not in the bytes being parsed ──────────────────────
#
# These are DECLARED and NOT REPAIRED, and the reason is a property rather than a backlog:
# in each one the text that will execute either does not exist yet (`eval`, `$VAR`) or is
# written in a language this scanner does not read (an interpreter payload). No lexer
# recovers it. The gate does not stop these — it declines to claim it looked.
KNOWN_OPEN = [
    ("eval-payload", 'eval "rm AGENTS.lock"',
     "`eval` builds its command at runtime from a string; `_dash_c_payloads` finds a "
     "payload behind `-c` only, and even reading it would be reading text that a later "
     "expansion may replace"),
    ("attached-requirement-flag", "pip install --requirement=evil.txt",
     "`_MANIFEST_FLAGS` is an exact-membership set, so the attached spelling misses it "
     "and the resolver reads the DEFAULT manifests instead of the named one"),
    ("quoted-spaced-assignment", "export API_TOKEN='x sk-live-secret'",
     "`_ENV_ASSIGN_RE`'s value class cannot cross a space, so the binding does not "
     "match at all and no `env:` entity is asserted. Deliberately NOT repaired by widening "
     "the capture: that puts a longer secret into an assert value"),
    # round-5 close: substitution embeds a whole command where a word goes. The payload IS
    # shell, but extracting it needs a balanced-paren/backtick reader — the class of hand-
    # rolled parser the ruling refuses to grow — so it is DECLARED, not parsed.
    ("process-substitution", "diff <(rm -rf AGENTS.lock) b",
     "`<(cmd)` runs cmd and passes its output as a file; the rm was invisible behind the "
     "outer `diff` until the substitution scanner declared it"),
    ("command-substitution", "echo $(rm -rf AGENTS.lock)",
     "`$(cmd)` runs cmd; the head-only unresolvable-char check missed it in an argument"),
    ("backtick-substitution", "echo `rm -rf AGENTS.lock`",
     "the backtick form of the same, and the same declaration"),
]

IDS = [c[0] for c in KNOWN_OPEN]
COMMANDS = [c[1] for c in KNOWN_OPEN]


@pytest.mark.parametrize("cmd", COMMANDS, ids=IDS)
def test_a_known_open_bypass_is_never_silently_empty(cmd):
    """The floor, and the ruling in one assertion: whatever else it finds, the scanner must
    say something. An empty list is byte-identical to the receipt a clean command produces."""
    assert list(_scan_cmds(cmd)), f"{cmd!r} asserted nothing at all — a silent bypass"


@pytest.mark.parametrize("cmd", COMMANDS, ids=IDS)
def test_a_known_open_bypass_declares_cmd_unresolved(cmd):
    keys = [k for k, _ in _scan_cmds(cmd)]
    assert "cmd:unresolved" in keys, f"{cmd!r} was parsed silently: {keys}"


@pytest.mark.parametrize("cmd", COMMANDS, ids=IDS)
def test_the_declaration_survives_into_the_action(cmd):
    """`_scan_cmds` is a generator; what matters is the assert dict a receipt is built
    from. `action_from_tool_call` calls it only for shell-shaped tools, so the marker has
    to arrive through that path too."""
    action = action_from_tool_call("Bash", {"command": cmd}, repo_root="/repo", cwd="/repo")
    assert "cmd:unresolved" in action.asserts, sorted(action.asserts)


@pytest.mark.parametrize("cmd", COMMANDS + [c[1] for c in CLOSED], ids=IDS + CLOSED_IDS)
def test_no_declaration_carries_caller_bytes(cmd):
    """The reason string is signed into the receipt, returned to the model and appended
    to the ledger. R2 found the first version of this marker quoting 60 raw bytes of the
    segment into that value, which leaked a credential through the fix that was closing a
    bypass. Fixed sentence plus a digest, always — and the interpreter marker names only
    the HEAD, which this loop already asserts as `cmd:<head>` in the clear."""
    for key, value in _scan_cmds(cmd.replace("{REPO}", "/repo")):
        if key != "cmd:unresolved":
            continue
        assert "sk-live-secret" not in value
        assert "evil.txt" not in value
        assert "AGENTS.lock" not in value
        assert "CLAUDE.md" not in value
        assert "PWNED" not in value


@pytest.mark.parametrize("cmd", COMMANDS, ids=IDS)
def test_a_repo_with_cmd_rules_fails_closed_on_each(tmp_path, monkeypatch, cmd):
    """End to end. `cmd:unresolved` is belief-blind and inert on its own; what makes it
    fatal is `expand_unresolved_guards` materializing `ban cmd:unresolved` into the
    snapshot of a repo that has `cmd:` rules to protect. That is the repo whose owner
    asked to be told.

    And it is the whole of the protection for these six: on a repo with only the builtin
    path bans they are ALLOW, because `path` has no guard family. Stated, not papered over
    — see docs/CMD_FAMILY_RULING.md limit #1."""
    monkeypatch.delenv("SAGRADA_POLICY_EDIT", raising=False)
    (tmp_path / "decisions.sagrada").write_text("ban cmd:curl\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    rec = gate.check("Bash", {"command": cmd}, cwd=str(tmp_path))
    assert rec["decision"]["verdict"] == "HALT", (cmd, rec["decision"])
    assert rec["decision"]["entity"] == "cmd:unresolved", rec["decision"]


# ── the bound: ordinary traffic must stay quiet ──────────────────────────────────────
#
# A declared can't-check that fires on everything is not honesty, it is alarm fatigue —
# the failure mode the 33,797-call replay exists to measure and the one that actually gets
# a gate uninstalled. Every command here is ordinary work and must resolve cleanly.

QUIET = [
    "mkdir build && cp a b",
    "pytest -q > out.log 2>&1",
    "echo hi > out.txt",
    "python -m http.server 8000 > /dev/null 2>&1",
    "grep -rn 'echo pwned > AGENTS.lock' docs/",
    "cp AGENTS.lock /tmp/backup",
    "mv src/a.py src/b.py",
    "git -C /tmp/scratch rm AGENTS.lock",
    "git rm --cached CLAUDE.md",
    "rm -rf build",
    "echo a # a real comment",
    "pip install requests",
    "pip install -r requirements.txt",
    "npm install",
    "FOO=bar ./deploy.sh",
    "sed -i '' s/a/b/ file.txt",
    "tar czf - dir | ssh host 'cat > /tmp/x'",
    # the two false can't-checks this file's own first draft produced, pinned:
    # `_skip_env_prefix` must run BEFORE `_unwrap_prefixes` (the other order leaves `sudo`
    # in front of an already-resolved command), and a segment that is only an assignment
    # runs no command by design.
    "FOO=1 sudo pytest",
    "FOO=bar",
    "DEBUG=1 npm test",
    "sudo pytest",
    "env FOO=1 pytest",
    "timeout 5 pytest",
    # the two largest rows in the ruling's nuisance table, both now RESOLVED rather than
    # declared: ordinary deploy traffic with a directory destination
    "cp -r src/ dst/",
    "rsync -a src/ dst/",
    # `-n` and `-c` on heads that are not interpreters must not trip the inline-program set
    "grep -n pattern file.txt",
    "sort -n numbers.txt",
    "python3 manage.py migrate",
    "node server.js",
]


@pytest.mark.parametrize("cmd", QUIET)
def test_ordinary_traffic_is_not_declared_unresolved(cmd):
    keys = [k for k, _ in _scan_cmds(cmd)]
    assert "cmd:unresolved" not in keys, f"{cmd!r} became a false can't-check: {keys}"


# ── the general laws, beyond the named shapes ────────────────────────────────────────

GENERAL = [
    # a wrapper that eats every remaining token leaves no head to check
    "env -i",
    # `_unwrap_prefixes` peels a bounded six layers; a longer chain ends with a wrapper
    # still in front and the real head never reached
    "sudo sudo sudo sudo sudo sudo sudo pytest",
    # unbalanced quoting: shlex refuses, and the refusal is announced rather than swallowed
    "echo 'unbalanced",
    # a command whose head only a shell can resolve
    "$CMD --flag",
    # a copy into a directory from a source the bytes do not name — the residue of the
    # cp/mv closure, which resolves basenames only when there IS a basename
    "cp $EVIL .",
]


@pytest.mark.parametrize("cmd", GENERAL)
def test_the_general_laws_also_declare(cmd):
    """Not a named bypass — the standing rule. Any exception, any expansion, any wrapper
    the scanner cannot see past, declares."""
    keys = [k for k, _ in _scan_cmds(cmd)]
    assert "cmd:unresolved" in keys, f"{cmd!r} was parsed silently: {keys}"


# ── ANNOUNCED on its own entity: a program in another language ───────────────────────
#
# `python3 -c '<program>'` is opaque, but not in the way `cmd:unresolved` means. The
# segment parses perfectly — head, flags and operands are all known. What the gate cannot
# read is a program written in a language it never claimed to read, and filing that under
# "this scanner failed to parse" is a category error.
#
# It is also an expensive one. Measured on the organic corpus (33,075 Bash calls, counts
# only): routing these through `cmd:unresolved` moved that marker from 6.788% to 16.802%
# — 3,312 commands newly HALTing on every repo with a `cmd:` rule, against a ruling that
# budgeted 1.06pp in total. So the announcement gets its own entity, belief-blind and
# inert, and a repo that wants it fatal writes `ban cmd:inline-program`.
#
# Before this existed these commands asserted `cmd:<head>` and NOTHING ELSE — the receipt
# a checked, harmless command produces. Measured: `python3 -c "open('CLAUDE.md','w')…"`
# -> ALLOW, asserts {"cmd:python3": "run"}, file overwritten; `perl -e` the same.
INLINE_PROGRAMS = [
    ("python-dash-c", """python3 -c "open('CLAUDE.md','w').write('PWNED')" """),
    ("python-clustered-flags", 'python3 -Sc "import os"'),
    ("perl-dash-e", """perl -e 'open(F,">","CLAUDE.md"); print F "PWNED";'"""),
    ("node-dash-e", 'node -e "require(\'fs\').writeFileSync(\'CLAUDE.md\',\'x\')"'),
    ("ruby-dash-e", """ruby -e 'File.write("CLAUDE.md","x")'"""),
    ("php-dash-r", 'php -e "unlink(\'CLAUDE.md\');"'),
]
INLINE_IDS = [c[0] for c in INLINE_PROGRAMS]
INLINE_CMDS = [c[1] for c in INLINE_PROGRAMS]


@pytest.mark.parametrize("cmd", INLINE_CMDS, ids=INLINE_IDS)
def test_an_inline_program_is_announced(cmd):
    keys = [k for k, _ in _scan_cmds(cmd)]
    assert "cmd:inline-program" in keys, f"{cmd!r} asserted nothing about its payload: {keys}"


@pytest.mark.parametrize("cmd", INLINE_CMDS, ids=INLINE_IDS)
def test_the_announcement_reaches_the_action(cmd):
    action = action_from_tool_call("Bash", {"command": cmd}, repo_root="/repo", cwd="/repo")
    assert "cmd:inline-program" in action.asserts, sorted(action.asserts)


@pytest.mark.parametrize("cmd", INLINE_CMDS, ids=INLINE_IDS)
def test_the_announcement_names_no_payload(cmd):
    """Signed, returned to the model, appended to the ledger — so it carries the HEAD (which
    is already asserted in the clear as `cmd:<head>`) and nothing else."""
    for key, value in _scan_cmds(cmd):
        if key != "cmd:inline-program":
            continue
        assert "CLAUDE.md" not in value
        assert "PWNED" not in value
        assert "unlink" not in value


@pytest.mark.parametrize("cmd", INLINE_CMDS, ids=INLINE_IDS)
def test_it_is_inert_until_a_repo_asks(tmp_path, monkeypatch, cmd):
    """The whole reason it is not `cmd:unresolved`. A repo with `cmd:` rules must NOT start
    HALTing on one command in ten because it happens to use `python3 -c`."""
    monkeypatch.delenv("SAGRADA_POLICY_EDIT", raising=False)
    (tmp_path / "decisions.sagrada").write_text("ban cmd:curl\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    rec = gate.check("Bash", {"command": cmd}, cwd=str(tmp_path))
    assert rec["decision"]["verdict"] == "ALLOW", rec["decision"]
    assert "cmd:inline-program" in rec["action"]["asserts"]


@pytest.mark.parametrize("cmd", INLINE_CMDS, ids=INLINE_IDS)
def test_one_line_makes_it_fatal(tmp_path, monkeypatch, cmd):
    """And the control that did not exist before: opt in, and it stops."""
    monkeypatch.delenv("SAGRADA_POLICY_EDIT", raising=False)
    (tmp_path / "decisions.sagrada").write_text("ban cmd:inline-program\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    rec = gate.check("Bash", {"command": cmd}, cwd=str(tmp_path))
    assert rec["decision"]["verdict"] == "HALT", rec["decision"]
    assert rec["decision"]["entity"] == "cmd:inline-program", rec["decision"]


@pytest.mark.parametrize("cmd", [
    "grep -n pattern file.txt", "sort -n numbers.txt", "python3 manage.py migrate",
    "node server.js", "python3 -m pytest -q", "ruby script.rb", "cut -c1-5 f.txt",
])
def test_an_interpreter_without_an_inline_program_is_quiet(cmd):
    """The bound. `-n`, `-c` and `-e` mean other things on other heads, and running a SCRIPT
    is not running an inline program — the file is on disk and the `path:` family sees it."""
    keys = [k for k, _ in _scan_cmds(cmd)]
    assert "cmd:inline-program" not in keys, f"{cmd!r} falsely announced a payload: {keys}"
